//! WebExtensions native messaging framing: 4-byte native-endian length + JSON.

use std::io::{Read, Write};
use std::sync::Mutex;

use serde_json::Value;
use tokio::sync::mpsc;
use tracing::{debug, warn};

/// Firefox allows up to 4 GB browser -> host. WebAuthn options are a few KB;
/// anything near this cap is not a real request.
pub const MAX_INCOMING: usize = 1024 * 1024;
/// Firefox rejects host -> browser messages above 1 MB.
const MAX_OUTGOING: usize = 1024 * 1024;

/// One step of reading the browser's message stream.
#[derive(Debug)]
pub enum Frame {
    Message(Value),
    /// Valid frame, not JSON: skipped, the stream continues.
    Malformed,
    /// Length prefix above [`MAX_INCOMING`]: the stream is abandoned.
    TooLarge(usize),
    /// End of input (or a truncated frame).
    End,
}

/// Reads one frame: 4-byte native-endian length, then that many bytes of
/// JSON. Memory is only allocated for bytes actually received, so a large
/// length prefix alone cannot make the host allocate.
pub fn read_frame<R: Read>(r: &mut R) -> Frame {
    let mut len = [0u8; 4];
    if r.read_exact(&mut len).is_err() {
        return Frame::End;
    }
    let len = u32::from_ne_bytes(len) as usize;
    if len > MAX_INCOMING {
        return Frame::TooLarge(len);
    }
    let mut buf = Vec::new();
    match r.take(len as u64).read_to_end(&mut buf) {
        Ok(n) if n == len => {}
        _ => return Frame::End,
    }
    match serde_json::from_slice::<Value>(&buf) {
        Ok(v) => Frame::Message(v),
        Err(e) => {
            warn!(%e, "ignoring malformed message");
            Frame::Malformed
        }
    }
}

/// Reads framed JSON messages from stdin on a blocking thread.
pub fn spawn_stdin_reader() -> mpsc::Receiver<Value> {
    let (tx, rx) = mpsc::channel(32);
    std::thread::Builder::new()
        .name("stdin-reader".into())
        .spawn(move || {
            let stdin = std::io::stdin();
            let mut stdin = stdin.lock();
            loop {
                match read_frame(&mut stdin) {
                    Frame::Message(v) => {
                        if tx.blocking_send(v).is_err() {
                            break;
                        }
                    }
                    Frame::Malformed => {}
                    Frame::TooLarge(len) => {
                        warn!(len, "incoming message too large; closing");
                        break;
                    }
                    Frame::End => break,
                }
            }
            debug!("stdin reader finished");
        })
        .expect("failed to spawn stdin reader thread");
    rx
}

/// Serialises framed JSON messages to stdout; safe to share between tasks.
pub struct Writer {
    stdout: Mutex<std::io::Stdout>,
}

impl Default for Writer {
    fn default() -> Self {
        Self::new()
    }
}

impl Writer {
    pub fn new() -> Self {
        Self { stdout: Mutex::new(std::io::stdout()) }
    }

    pub fn send(&self, msg: &Value) {
        let bytes = match serde_json::to_vec(msg) {
            Ok(b) => b,
            Err(e) => {
                warn!(%e, "could not serialise outgoing message");
                return;
            }
        };
        if bytes.len() > MAX_OUTGOING {
            warn!(len = bytes.len(), "outgoing message exceeds the 1 MB limit; dropped");
            return;
        }
        let mut out = self.stdout.lock().unwrap_or_else(|p| p.into_inner());
        let len = (bytes.len() as u32).to_ne_bytes();
        let result = out
            .write_all(&len)
            .and_then(|_| out.write_all(&bytes))
            .and_then(|_| out.flush());
        if let Err(e) = result {
            warn!(%e, "could not write to stdout");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut v = (body.len() as u32).to_ne_bytes().to_vec();
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn reads_messages_skips_malformed_and_stops_at_truncation() {
        let mut data = frame(br#"{"type":"ping"}"#);
        data.extend(frame(b"not json"));
        data.extend(frame(br#"{"type":"cancel","id":"1"}"#));
        data.extend_from_slice(&[9, 0, 0, 0, b'{']);
        let mut r = Cursor::new(data);
        assert!(matches!(read_frame(&mut r), Frame::Message(v) if v["type"] == "ping"));
        assert!(matches!(read_frame(&mut r), Frame::Malformed));
        assert!(matches!(read_frame(&mut r), Frame::Message(v) if v["type"] == "cancel"));
        assert!(matches!(read_frame(&mut r), Frame::End));
    }

    #[test]
    fn oversized_length_is_refused_without_reading() {
        let mut r = Cursor::new(((MAX_INCOMING + 1) as u32).to_ne_bytes().to_vec());
        assert!(matches!(read_frame(&mut r), Frame::TooLarge(_)));
    }
}
