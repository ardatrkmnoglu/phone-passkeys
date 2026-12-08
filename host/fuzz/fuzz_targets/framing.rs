//! Browser -> host stream: length-prefixed JSON frames, then the "start"
//! message fields. Must never panic or allocate more than the frame cap.
#![no_main]
use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use phone_passkeys_host::ceremony::StartRequest;
use phone_passkeys_host::messaging::{read_frame, Frame};

fuzz_target!(|data: &[u8]| {
    let mut r = Cursor::new(data);
    for _ in 0..64 {
        match read_frame(&mut r) {
            Frame::Message(v) => {
                let _ = serde_json::from_value::<StartRequest>(v.clone());
                let _ = serde_json::to_vec(&v);
            }
            Frame::Malformed => {}
            Frame::TooLarge(_) | Frame::End => break,
        }
    }
});
