#![no_main]
#![forbid(unsafe_code)]

use keri_protocol::event::key_state::{KeyStateRecord, compare};
use keri_protocol::serialization::Sad;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Anything accepted writes a map that reads back to the same record and equals itself. The
    // map may differ from the input: hex fields with leading zeros (as keripy accepts) are
    // written canonically.
    if let Ok(map) = Sad::from_json_bytes(data) {
        if let Ok(record) = KeyStateRecord::from_sad(&map) {
            match record.to_sad() {
                Ok(written) => {
                    assert_eq!(
                        KeyStateRecord::from_sad(&written).ok().as_ref(),
                        Some(&record),
                        "a written key state did not read back"
                    );
                }
                Err(error) => panic!("a read key state failed to write: {error}"),
            }
            match compare(&record, &record) {
                Ok(difference) => assert_eq!(
                    difference.sequence_number(),
                    record.sequence_number(),
                    "a key state compared against itself reported another sequence number"
                ),
                Err(error) => panic!("a key state could not be compared with itself: {error}"),
            }
        }
    }
});
