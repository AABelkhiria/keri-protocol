#![no_main]
#![forbid(unsafe_code)]

use keri_protocol::stream::{StreamError, parse_stream};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Every prefix of a stream that parses: it is refused as cut short, or it parses to the
    // leading messages of the whole stream and accounts for every byte of the prefix.
    let Some((&step, data)) = data.split_first() else {
        return;
    };
    let Ok(whole) = parse_stream(data) else {
        return;
    };
    let step = usize::from(step).max(1);
    for cut in (0..data.len()).step_by(step) {
        let prefix = data.get(..cut).unwrap_or_default();
        match parse_stream(prefix) {
            Ok(parsed) => {
                assert!(
                    parsed.len() <= whole.len(),
                    "a prefix holds more messages than the stream"
                );
                let mut reassembled = Vec::new();
                for (message, original) in parsed.iter().zip(&whole) {
                    assert_eq!(message.event().raw(), original.event().raw());
                    assert!(original.attachments().raw().starts_with(message.attachments().raw()));
                    reassembled.extend_from_slice(message.event().raw());
                    reassembled.extend_from_slice(message.attachments().raw());
                }
                assert_eq!(reassembled, prefix, "a parsed prefix does not reassemble into itself");
            }
            Err(StreamError::Truncated { .. } | StreamError::EmptyInput) => {}
            Err(error) => panic!("a prefix of a valid stream failed otherwise: {error}"),
        }
    }
});
