//! Exact reply-route fixtures from keripy's router and handlers, since signify-ts never reads a
//! reply. See `fixtures/reply-route-keripy/README.md`.

use std::error::Error;

use keri_protocol::event::EventError;
use keri_protocol::event::reply::ReplyMessage;
use keri_protocol::event::reply::route::{ReplyRoute, Role, RouteAction, Scheme};
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::serialization::{Sad, SerializedEvent};
use serde::Deserialize;

const REFERENCE_SHA: &str = "4ce4cc79e06653f77342be1bf604086b89b1f090";

#[derive(Debug, Deserialize)]
struct Fixture {
    schema_version: u8,
    upstream: String,
    reference_sha: String,
    reference_version: String,
    generated_on: String,
    sources: Vec<String>,
    timestamp: String,
    roles: Vec<String>,
    schemes: Vec<String>,
    cases: Vec<RouteCase>,
    rejected_cases: Vec<RejectedCase>,
}

#[derive(Debug, Deserialize)]
struct RouteCase {
    name: String,
    route: String,
    attributes_json: String,
    said: String,
    raw: String,
    raw_hex: String,
    keripy_outcome: Outcome,
}

/// What keripy's handler stored: its database keys and the value.
#[derive(Debug, Deserialize)]
struct Outcome {
    handler: String,
    #[serde(default)]
    keys: Vec<String>,
    #[serde(default)]
    allowed: Option<bool>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    oobi: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    identifier: Option<String>,
    #[serde(default)]
    said: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RejectedCase {
    name: String,
    raw: String,
    raw_hex: String,
    reference_error_category: String,
    reference_error_message: String,
    rust_error_category: String,
}

fn fixture() -> Result<Fixture, Box<dyn Error>> {
    Ok(serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/reply-route-keripy/v1.json"
    )))?)
}

fn decode_hex(input: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if !input.len().is_multiple_of(2) {
        return Err("odd-length hexadecimal fixture field".into());
    }
    (0..input.len())
        .step_by(2)
        .map(|index| {
            input
                .get(index..index + 2)
                .ok_or_else(|| Box::<dyn Error>::from("hexadecimal fixture slice out of range"))
                .and_then(|pair| u8::from_str_radix(pair, 16).map_err(Into::into))
        })
        .collect()
}

/// Reads a reply the way keripy does: SAID and layout first, then the route.
fn read(raw: &[u8]) -> Result<(ReplyMessage, Result<ReplyRoute, EventError>), EventError> {
    let serialized = SerializedEvent::parse(raw).map_err(|_| EventError::UnexpectedFieldShape { label: "v" })?;
    let reply = ReplyMessage::from_serialized(serialized)?;
    let route = ReplyRoute::from_reply(&reply);
    Ok((reply, route))
}

/// The keys and value keripy's handler would have stored for this route.
fn stored(route: &ReplyRoute) -> Result<Outcome, Box<dyn Error>> {
    Ok(match route {
        ReplyRoute::EndRole { action, end_role } => Outcome {
            handler: "end_role".to_owned(),
            keys: vec![
                end_role.controller().qb64()?,
                end_role.role().as_str().to_owned(),
                end_role.endpoint().qb64()?,
            ],
            allowed: Some(*action == RouteAction::Add),
            enabled: None,
            url: None,
            oobi: None,
            source: None,
            identifier: None,
            said: None,
        },
        ReplyRoute::LocationScheme(location) => Outcome {
            handler: "loc_scheme".to_owned(),
            keys: vec![location.endpoint().qb64()?, location.scheme().as_str().to_owned()],
            allowed: None,
            enabled: None,
            url: Some(location.url().to_owned()),
            oobi: None,
            source: None,
            identifier: None,
            said: None,
        },
        ReplyRoute::KeyStateNotice { source, state } => Outcome {
            handler: "key_state_notice".to_owned(),
            keys: Vec::new(),
            allowed: None,
            enabled: None,
            url: None,
            oobi: None,
            source: Some(source.qb64()?),
            identifier: Some(state.identifier().qb64()?),
            said: Some(state.said().qb64()?),
        },
        ReplyRoute::WatcherObservation {
            watcher,
            action,
            observation,
        } => Outcome {
            handler: "add_watched".to_owned(),
            keys: vec![
                observation.controller().qb64()?,
                watcher.qb64()?,
                observation.observed().qb64()?,
            ],
            allowed: None,
            enabled: Some(*action == RouteAction::Add),
            url: None,
            oobi: observation.oobi_url().map(str::to_owned),
            source: None,
            identifier: None,
            said: None,
        },
    })
}

#[test]
fn fixture_metadata_matches_the_pinned_keripy_reference() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    assert_eq!(fixture.schema_version, 1);
    assert_eq!(fixture.upstream, "https://github.com/WebOfTrust/keripy.git");
    assert_eq!(fixture.reference_sha, REFERENCE_SHA);
    assert_eq!(fixture.reference_version, "1.3.6");
    assert_ne!(fixture.generated_on, "");
    assert_eq!(
        fixture.sources,
        [
            "src/keri/core/eventing.py",
            "src/keri/core/routing.py",
            "src/keri/kering.py"
        ]
    );
    let roles: Vec<&str> = Role::ALL.iter().map(|role| role.as_str()).collect();
    assert_eq!(fixture.roles, roles);
    let schemes: Vec<&str> = Scheme::ALL.iter().map(|scheme| scheme.as_str()).collect();
    assert_eq!(fixture.schemes, schemes);
    Ok(())
}

#[test]
fn every_reply_keripy_accepts_reads_into_what_keripy_stored() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    assert_eq!(fixture.cases.len(), 9);
    for case in &fixture.cases {
        let raw = decode_hex(&case.raw_hex)?;
        assert_eq!(raw, case.raw.as_bytes(), "case {} raw and raw_hex disagree", case.name);
        let (reply, route) = read(&raw)?;
        let route = route?;
        assert_eq!(reply.said().qb64()?, case.said, "case {}", case.name);
        assert_eq!(reply.route(), Some(case.route.as_str()), "case {}", case.name);
        let attributes = Sad::from_json_bytes(case.attributes_json.as_bytes())?;
        assert_eq!(reply.attributes(), &attributes, "case {} attributes", case.name);

        let ours = stored(&route)?;
        let keripy = &case.keripy_outcome;
        assert_eq!(ours.handler, keripy.handler, "case {} handler", case.name);
        assert_eq!(ours.keys, keripy.keys, "case {} keys", case.name);
        assert_eq!(ours.allowed, keripy.allowed, "case {} allowed", case.name);
        assert_eq!(ours.enabled, keripy.enabled, "case {} enabled", case.name);
        assert_eq!(ours.url, keripy.url, "case {} url", case.name);
        assert_eq!(ours.oobi, keripy.oobi, "case {} oobi", case.name);
        assert_eq!(ours.source, keripy.source, "case {} source", case.name);
        assert_eq!(ours.identifier, keripy.identifier, "case {} identifier", case.name);
        assert_eq!(ours.said, keripy.said, "case {} key state said", case.name);

        // The typed route rebuilds the exact reply keripy built.
        let rebuilt = route.to_reply(Timestamp::parse(&fixture.timestamp)?)?;
        assert_eq!(rebuilt.raw(), raw, "case {} does not rebuild", case.name);
    }
    Ok(())
}

#[test]
fn keripy_rejections_map_to_stable_rust_error_categories() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    assert_eq!(fixture.rejected_cases.len(), 11);
    for case in &fixture.rejected_cases {
        let raw = decode_hex(&case.raw_hex)?;
        assert_eq!(
            raw,
            case.raw.as_bytes(),
            "rejected case {} raw and raw_hex disagree",
            case.name
        );
        assert_eq!(
            case.reference_error_category, "ValidationError",
            "rejected case {}",
            case.name
        );
        assert_ne!(case.reference_error_message, "");
        let error = match read(&raw) {
            Err(error) | Ok((_, Err(error))) => error,
            Ok((_, Ok(route))) => return Err(format!("rejected case {} read as {route:?}", case.name).into()),
        };
        let matches = match case.rust_error_category.as_str() {
            "Said" => matches!(error, EventError::Said { .. }),
            "UnknownReplyRoute" => matches!(error, EventError::UnknownReplyRoute { .. }),
            "MissingAttribute" => matches!(error, EventError::MissingAttribute { .. }),
            "UnknownRole" => matches!(error, EventError::UnknownRole { .. }),
            "UnknownScheme" => matches!(error, EventError::UnknownScheme { .. }),
            "UrlSchemeMismatch" => matches!(error, EventError::UrlSchemeMismatch { .. }),
            other => return Err(format!("unknown rust error category {other}").into()),
        };
        assert!(matches, "rejected case {} produced {error:?}", case.name);
    }
    Ok(())
}
