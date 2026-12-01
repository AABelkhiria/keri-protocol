#![no_main]
#![forbid(unsafe_code)]

use keri_protocol::event::EventError;
use keri_protocol::event::exchange::ExchangeMessage;
use keri_protocol::said::{DEFAULT_SAID_LABEL, SaidVerification};
use keri_protocol::stream::Message;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(parsed) = Message::parse(data) else {
        return;
    };
    let message = parsed.message();
    let Ok(exchange) = ExchangeMessage::from_serialized(message.event().clone()) else {
        return;
    };

    // An accepted message is the bytes it was read from, and its identifier verifies.
    assert_eq!(exchange.raw(), message.event().raw());
    assert!(
        exchange
            .said()
            .verify(exchange.sad(), DEFAULT_SAID_LABEL, SaidVerification::strict())
            .is_ok(),
        "an accepted exchange does not verify against its own identifier",
    );
    assert!(exchange.route().is_some() && exchange.sender().is_some() && exchange.recipient().is_some());
    assert!(exchange.modifiers().is_some() && exchange.attributes().is_some());

    let pathed = message.attachments().pathed_material();
    for material in pathed {
        if let Ok((_, addressed)) = material.split() {
            assert!(material.raw().ends_with(addressed), "a split invented material");
        }
    }
    match exchange.embedded(pathed) {
        Ok(embedded) => {
            let block = exchange.embeds().map_or(0, |embeds| embeds.len());
            assert!(
                embedded.len() <= block,
                "more embeds were returned than the block holds"
            );
            for embed in &embedded {
                assert!(exchange.embeds().is_some_and(|embeds| embeds.contains(embed.label())));
                assert!(embed.stream().starts_with(embed.raw()));
                assert!(embed.stream().ends_with(embed.attachments()));
            }
            // Reading is deterministic.
            assert_eq!(exchange.embedded(pathed).ok(), Some(embedded));
        }
        Err(
            EventError::Cesr { .. }
            | EventError::UnknownEmbedLabel { .. }
            | EventError::NestedEmbedPath { .. }
            | EventError::UnexpectedFieldShape { .. }
            | EventError::Sad { .. },
        ) => {}
        Err(error) => panic!("unexpected embed failure: {error}"),
    }
});
