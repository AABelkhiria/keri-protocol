//! Best-available-data acceptance of replies.
//!
//! Decides whether an incoming reply replaces the one accepted for the same route key:
//!
//! - non-transferable signer: newer when its timestamp is later;
//! - transferable signer: newer when its signing establishment event is later, or the same with a
//!   later timestamp.
//!
//! The signature must be the authority's and verify (a group against the signer's establishment
//! event it names). An unknown event or an unmet threshold escrows rather than refuses.
//!
//! Ports `Revery.acceptReply` (keripy `src/keri/core/routing.py`) with `validateSigs` and
//! `verifySigs` (`src/keri/core/eventing.py`) as a pure decision: the caller supplies
//! [`AcceptedReply`] and [`SignerEvents`], and handles storage, escrow and skipping its own keys
//! on non-local replies.

use keri_cesr::crypto::signature::IndexedSignature;
use keri_cesr::crypto::verifier::VerificationKey;

use crate::event::error::EventError;
use crate::event::key_state::threshold_value;
use crate::event::reply::ReplyMessage;
use crate::event::timestamp::Timestamp;
use crate::prefix::IdentifierPrefix;
use crate::serialization::SerializedEvent;
use crate::stream::{Attachments, TransferableSignatureGroup};

/// What was accepted before for the same route key, keripy's stored date and signature group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcceptedReply {
    timestamp: Timestamp,
    establishment: Option<u128>,
}

impl AcceptedReply {
    /// A reply accepted at `timestamp`, signed by a non-transferable key.
    #[must_use]
    pub const fn new(timestamp: Timestamp) -> Self {
        Self {
            timestamp,
            establishment: None,
        }
    }

    /// Records it was signed transferably from the establishment event at `sequence_number`.
    #[must_use]
    pub const fn signed_at(mut self, sequence_number: u128) -> Self {
        self.establishment = Some(sequence_number);
        self
    }

    /// Returns when the accepted reply was made.
    #[must_use]
    pub const fn timestamp(&self) -> &Timestamp {
        &self.timestamp
    }

    /// Returns the establishment event that signed it, when transferable.
    #[must_use]
    pub const fn establishment(&self) -> Option<u128> {
        self.establishment
    }
}

/// The signer's key event log, as far as the caller holds it.
pub trait SignerEvents {
    /// Returns the latest event `signer` accepted at `sequence_number`, keripy's `getKeLast`.
    fn event_at(&self, signer: &IdentifierPrefix, sequence_number: u128) -> Option<SerializedEvent>;
}

/// Why a signature was passed over.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Skip {
    /// It was made by someone other than the reply's authority.
    NotFromAuthority,
    /// The reply is not newer than the one already accepted.
    Stale,
    /// The signature does not verify.
    InvalidSignature,
}

/// Why a reply was set aside for later.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Escrow {
    /// The signer's establishment event at the named sequence number is not yet known.
    MissingEstablishment,
    /// The verified signatures do not yet meet the signer's threshold.
    BelowThreshold,
}

/// What became of one attached signature or signature group.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Outcome {
    /// It establishes the reply.
    Accepted,
    /// It was passed over.
    Skipped(Skip),
    /// The reply waits on it.
    Escrowed(Escrow),
}

/// The decision over every signature attached to one reply.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Acceptance {
    couples: Vec<Outcome>,
    groups: Vec<Outcome>,
}

impl Acceptance {
    /// Returns whether any signature established the reply.
    #[must_use]
    pub fn is_accepted(&self) -> bool {
        self.couples
            .iter()
            .chain(&self.groups)
            .any(|outcome| *outcome == Outcome::Accepted)
    }

    /// Returns whether any signature group set the reply aside for later.
    #[must_use]
    pub fn is_escrowed(&self) -> bool {
        self.groups
            .iter()
            .any(|outcome| matches!(outcome, Outcome::Escrowed(_)))
    }

    /// Returns each receipt couple's outcome, stopping after the first accepted (as keripy does).
    #[must_use]
    pub fn couples(&self) -> &[Outcome] {
        &self.couples
    }

    /// Returns the outcome of each transferable signature group, in attachment order.
    #[must_use]
    pub fn groups(&self) -> &[Outcome] {
        &self.groups
    }
}

/// Decides whether `reply`, signed as `attachments` say, replaces what was accepted before for
/// the same route key on behalf of `authority`.
///
/// # Errors
///
/// Where keripy raises: [`EventError::SignatureGroupMismatch`] if the signer's event is not the
/// one the group names; [`EventError::NoSigningKeys`]; [`EventError::SigningThresholdExceedsKeys`];
/// [`EventError::NoVerifiedSignatures`] if no group signature verifies; layered parsing errors.
pub fn accept(
    reply: &ReplyMessage,
    attachments: &Attachments,
    authority: &IdentifierPrefix,
    prior: Option<&AcceptedReply>,
    events: &impl SignerEvents,
) -> Result<Acceptance, EventError> {
    let mut acceptance = Acceptance::default();
    let newer_than_prior = prior.is_none_or(|prior| reply.timestamp() > &prior.timestamp);

    for couple in attachments.receipt_couples() {
        let outcome =
            if authority.qb64().map_err(EventError::prefix)? != couple.verifier().qb64().map_err(EventError::crypto)? {
                Outcome::Skipped(Skip::NotFromAuthority)
            } else if !newer_than_prior {
                Outcome::Skipped(Skip::Stale)
            } else if couple.verifier().verify(couple.signature().raw(), reply.raw()).is_err() {
                Outcome::Skipped(Skip::InvalidSignature)
            } else {
                Outcome::Accepted
            };
        acceptance.couples.push(outcome);
        if outcome == Outcome::Accepted {
            break;
        }
    }

    for group in attachments.transferable_signature_groups() {
        let outcome = group_outcome(reply, group, authority, prior, events)?;
        acceptance.groups.push(outcome);
    }
    Ok(acceptance)
}

fn group_outcome(
    reply: &ReplyMessage,
    group: &TransferableSignatureGroup,
    authority: &IdentifierPrefix,
    prior: Option<&AcceptedReply>,
    events: &impl SignerEvents,
) -> Result<Outcome, EventError> {
    if group.identifier() != authority {
        return Ok(Outcome::Skipped(Skip::NotFromAuthority));
    }
    let sequence_number = group.sequence_number().value();
    // keripy compares establishment events only when the prior reply was itself signed by a
    // transferable group, and compares timestamps only when both name the same event.
    if let Some(prior) = prior
        && let Some(prior_establishment) = prior.establishment
    {
        if sequence_number < prior_establishment {
            return Ok(Outcome::Skipped(Skip::Stale));
        }
        if sequence_number == prior_establishment && reply.timestamp() <= &prior.timestamp {
            return Ok(Outcome::Skipped(Skip::Stale));
        }
    }

    let Some(event) = events.event_at(group.identifier(), sequence_number) else {
        return Ok(Outcome::Escrowed(Escrow::MissingEstablishment));
    };
    if event.said() != Some(group.said().qb64().map_err(EventError::said)?.as_str()) {
        return Err(EventError::SignatureGroupMismatch { sequence_number });
    }
    let keys = event.verification_keys().map_err(EventError::serialization)?;
    if keys.is_empty() {
        return Err(EventError::NoSigningKeys { sequence_number });
    }
    let threshold = event
        .sad()
        .get("kt")
        .ok_or(EventError::UnexpectedFieldShape { label: "kt" })
        .and_then(|value| threshold_value(value, "kt", true))?;
    if threshold.size() > u128::try_from(keys.len()).unwrap_or(u128::MAX) {
        return Err(EventError::SigningThresholdExceedsKeys {
            required: threshold.size(),
            keys: keys.len(),
        });
    }

    let indices = verified_indices(group.signatures(), &keys, reply.raw());
    if indices.is_empty() {
        return Err(EventError::NoVerifiedSignatures { sequence_number });
    }
    if threshold.is_satisfied_by(&indices).map_err(EventError::threshold)? {
        Ok(Outcome::Accepted)
    } else {
        Ok(Outcome::Escrowed(Escrow::BelowThreshold))
    }
}

/// keripy's `verifySigs`: dedupes, then keeps indices that verify (out-of-range ones are dropped).
fn verified_indices(signatures: &[IndexedSignature], keys: &[VerificationKey], message: &[u8]) -> Vec<usize> {
    let mut seen: Vec<&IndexedSignature> = Vec::with_capacity(signatures.len());
    let mut indices = Vec::new();
    for signature in signatures {
        if seen.contains(&signature) {
            continue;
        }
        seen.push(signature);
        let Ok(index) = usize::try_from(signature.index()) else {
            continue;
        };
        if let Some(key) = keys.get(index)
            && key.verify(signature.raw(), message).is_ok()
        {
            indices.push(index);
        }
    }
    indices
}
