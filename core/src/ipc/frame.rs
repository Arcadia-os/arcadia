//! Vsock wire framing (Phase 4).
//!
//! Phase 3 shipped a bare length-prefixed echo so we could prove the transport.
//! This module replaces that with a typed, versioned frame the guest agent and
//! the orchestrator both speak.
//!
//! ## Wire layout
//!
//! Every frame is a fixed [`HEADER_LEN`]-byte header followed by a CBOR body:
//!
//! ```text
//! offset  size  field       notes
//! ------  ----  ----------  --------------------------------------------------
//!  0      1     version     PROTOCOL_VERSION; bump on any incompatible change
//!  1      1     msg_type    MsgType discriminant
//!  2      8     corr_id     u64 LE — correlates a reply to its request
//! 10      4     body_len    u32 LE — CBOR body length, capped at MAX_BODY_BYTES
//! 14      N     body        ciborium-encoded payload for `msg_type`
//! ```
//!
//! The **version byte lives at offset 0** on purpose: a peer speaking a future
//! protocol is detected before we trust any other header field, so a v2 guest
//! talking to a v1 host fails loudly instead of misparsing a length.
//!
//! CBOR (not bincode/JSON) because it is self-describing — the guest agent
//! already speaks it — and stays compact for the `LogChunk` hot path.

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Protocol version carried in byte 0 of every frame. Bump only on a wire-
/// incompatible change; additive `MsgType` variants do not require a bump
/// because unknown types are surfaced as [`FrameError::UnknownType`] rather
/// than silently misparsed.
pub const PROTOCOL_VERSION: u8 = 1;

/// Fixed header size: `version(1)` + `msg_type(1)` + `corr_id(8)` + `body_len(4)`.
pub const HEADER_LEN: usize = 14;

/// Hard ceiling on a single frame's CBOR body. Mirrors the Phase-3 echo cap so
/// a misbehaving guest can't push the listener into an unbounded allocation.
/// `LogChunk` is the only message that approaches this; it chunks above it.
pub const MAX_BODY_BYTES: u32 = 64 * 1024;

/// Message discriminants. The numeric values are part of the wire contract —
/// keep them stable and only append. Gaps are fine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    /// Guest → host handshake; carries the guest's advertised identity.
    Hello    = 1,
    /// Liveness probe (either direction).
    Ping     = 2,
    /// Reply to a [`MsgType::Ping`], echoing its `corr_id`.
    Pong     = 3,
    /// Guest → host log shipping. May be one of many chunks for a large line.
    LogChunk = 4,
    /// Graceful teardown; the sender will send no further frames.
    Goodbye  = 5,
}

impl MsgType {
    /// Map a wire discriminant back to a `MsgType`.
    fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            1 => Self::Hello,
            2 => Self::Ping,
            3 => Self::Pong,
            4 => Self::LogChunk,
            5 => Self::Goodbye,
            other => return Err(frame_err(FrameError::UnknownType(other))),
        })
    }
}

/// Decoded frame body. The variant always matches the header's [`MsgType`];
/// [`Frame::decode`] enforces that pairing so callers can trust it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Hello(Hello),
    Ping,
    Pong,
    LogChunk(LogChunk),
    Goodbye(Goodbye),
}

impl Body {
    const fn msg_type(&self) -> MsgType {
        match self {
            Self::Hello(_)    => MsgType::Hello,
            Self::Ping        => MsgType::Ping,
            Self::Pong        => MsgType::Pong,
            Self::LogChunk(_) => MsgType::LogChunk,
            Self::Goodbye(_)  => MsgType::Goodbye,
        }
    }
}

/// Guest handshake payload. The host validates `protocol` against
/// [`PROTOCOL_VERSION`] and records `agent` in the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// Protocol version the guest agent believes it speaks. Redundant with the
    /// header version byte, but kept in-body so a mismatch is auditable.
    pub protocol: u8,
    /// Free-form guest agent identifier (name/version). Bounded by the body cap.
    pub agent:    String,
}

/// A chunk of guest log output. Large lines are split across several
/// `LogChunk`s with `last = false` on all but the final chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogChunk {
    /// Monotonic per-connection sequence number; lets the host detect gaps.
    pub seq:  u64,
    /// UTF-8 log bytes. Kept as `String` so the host can forward straight to
    /// `tracing` without a lossy re-decode.
    pub data: String,
    /// `true` on the final chunk of a logical line.
    pub last: bool,
}

/// Graceful teardown payload; `reason` is surfaced in the connection-close log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Goodbye {
    pub reason: String,
}

/// A fully-formed protocol frame: a correlation id plus a typed body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Correlates a reply to its request. A request picks a fresh id; the reply
    /// echoes it. Unsolicited frames (e.g. `LogChunk`) use `0`.
    pub corr_id: u64,
    pub body:    Body,
}

impl Frame {
    /// Build a frame with an explicit correlation id.
    #[must_use]
    pub const fn new(corr_id: u64, body: Body) -> Self { Self { corr_id, body } }

    /// Serialize to the wire: [`HEADER_LEN`]-byte header + CBOR body.
    ///
    /// # Errors
    /// Returns [`Error::Ipc`] if the CBOR body exceeds [`MAX_BODY_BYTES`] or the
    /// ciborium encoder fails (which for owned in-memory buffers is unexpected).
    pub fn encode(&self) -> Result<Vec<u8>> {
        let body = encode_body(&self.body)?;
        let body_len = u32::try_from(body.len())
            .map_err(|_| frame_err(FrameError::BodyTooLarge(body.len())))?;
        if body_len > MAX_BODY_BYTES {
            return Err(frame_err(FrameError::BodyTooLarge(body.len())));
        }

        let mut out = Vec::with_capacity(HEADER_LEN + body.len());
        out.push(PROTOCOL_VERSION);
        out.push(self.body.msg_type() as u8);
        out.extend_from_slice(&self.corr_id.to_le_bytes());
        out.extend_from_slice(&body_len.to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Parse a header + already-read body slice back into a `Frame`.
    ///
    /// `header` must be exactly [`HEADER_LEN`] bytes and `body` must be exactly
    /// the length the header advertised — the caller (the connection reader)
    /// owns the "read header, then read `body_len` bytes" dance so this stays a
    /// pure function that is trivial to unit-test.
    ///
    /// # Errors
    /// [`Error::Ipc`] on a version mismatch, unknown message type, body length
    /// disagreement, or a CBOR body that doesn't match its declared type.
    pub fn decode(header: &[u8], body: &[u8]) -> Result<Self> {
        if header.len() != HEADER_LEN {
            return Err(frame_err(FrameError::ShortHeader(header.len())));
        }
        let version = header[0];
        if version != PROTOCOL_VERSION {
            return Err(frame_err(FrameError::Version {
                got:      version,
                expected: PROTOCOL_VERSION,
            }));
        }
        let msg_type = MsgType::from_u8(header[1])?;
        let corr_id = u64::from_le_bytes(
            header[2..10].try_into().expect("slice is 8 bytes by construction"),
        );
        let declared = u32::from_le_bytes(
            header[10..14].try_into().expect("slice is 4 bytes by construction"),
        );
        if declared > MAX_BODY_BYTES {
            return Err(frame_err(FrameError::BodyTooLarge(declared as usize)));
        }
        if body.len() != declared as usize {
            return Err(frame_err(FrameError::LengthMismatch {
                declared,
                actual: body.len(),
            }));
        }

        let body = decode_body(msg_type, body)?;
        Ok(Self { corr_id, body })
    }

    /// The declared body-length field from a header slice, so a streaming reader
    /// knows how many more bytes to pull before calling [`Frame::decode`].
    ///
    /// # Errors
    /// [`Error::Ipc`] on a short header, version mismatch, or an oversized
    /// declared length — all conditions that mean the caller should drop the
    /// connection rather than read a bogus body length off the wire.
    pub fn body_len_from_header(header: &[u8]) -> Result<u32> {
        if header.len() != HEADER_LEN {
            return Err(frame_err(FrameError::ShortHeader(header.len())));
        }
        if header[0] != PROTOCOL_VERSION {
            return Err(frame_err(FrameError::Version {
                got:      header[0],
                expected: PROTOCOL_VERSION,
            }));
        }
        let declared = u32::from_le_bytes(
            header[10..14].try_into().expect("slice is 4 bytes by construction"),
        );
        if declared > MAX_BODY_BYTES {
            return Err(frame_err(FrameError::BodyTooLarge(declared as usize)));
        }
        Ok(declared)
    }
}

fn encode_body(body: &Body) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let r = match body {
        Body::Hello(h)    => ciborium::into_writer(h, &mut buf),
        Body::LogChunk(l) => ciborium::into_writer(l, &mut buf),
        Body::Goodbye(g)  => ciborium::into_writer(g, &mut buf),
        // Ping/Pong carry no payload — an empty body keeps the frame minimal.
        Body::Ping | Body::Pong => Ok(()),
    };
    r.map_err(|e| frame_err(FrameError::Cbor(e.to_string())))?;
    Ok(buf)
}

fn decode_body(msg_type: MsgType, body: &[u8]) -> Result<Body> {
    Ok(match msg_type {
        MsgType::Hello    => Body::Hello(from_cbor(body)?),
        MsgType::LogChunk => Body::LogChunk(from_cbor(body)?),
        MsgType::Goodbye  => Body::Goodbye(from_cbor(body)?),
        MsgType::Ping => {
            reject_nonempty(body)?;
            Body::Ping
        }
        MsgType::Pong => {
            reject_nonempty(body)?;
            Body::Pong
        }
    })
}

fn from_cbor<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T> {
    ciborium::from_reader(body).map_err(|e| frame_err(FrameError::Cbor(e.to_string())))
}

fn reject_nonempty(body: &[u8]) -> Result<()> {
    if body.is_empty() {
        Ok(())
    } else {
        Err(frame_err(FrameError::UnexpectedBody(body.len())))
    }
}

/// Structured framing failures. Rendered into [`Error::Ipc`] so the rest of the
/// stack keeps a single ipc error variant, but kept as its own enum here so the
/// unit tests can assert on the exact failure without string matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    ShortHeader(usize),
    Version { got: u8, expected: u8 },
    UnknownType(u8),
    BodyTooLarge(usize),
    LengthMismatch { declared: u32, actual: usize },
    UnexpectedBody(usize),
    Cbor(String),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ShortHeader(n) => write!(f, "short header: {n} bytes, need {HEADER_LEN}"),
            Self::Version { got, expected } => {
                write!(f, "protocol version {got}, this host speaks {expected}")
            }
            Self::UnknownType(t) => write!(f, "unknown message type {t}"),
            Self::BodyTooLarge(n) => {
                write!(f, "body {n} bytes exceeds cap {MAX_BODY_BYTES}")
            }
            Self::LengthMismatch { declared, actual } => {
                write!(f, "body length {actual} != declared {declared}")
            }
            Self::UnexpectedBody(n) => write!(f, "empty-body message carried {n} bytes"),
            Self::Cbor(e) => write!(f, "cbor: {e}"),
        }
    }
}

fn frame_err(e: FrameError) -> Error { Error::Ipc(e.to_string()) }

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(frame: &Frame) -> Frame {
        let bytes = frame.encode().expect("encode");
        assert!(bytes.len() >= HEADER_LEN);
        let (header, body) = bytes.split_at(HEADER_LEN);
        // The reader would learn body_len from the header first; check it agrees.
        let declared = Frame::body_len_from_header(header).expect("body_len");
        assert_eq!(declared as usize, body.len());
        Frame::decode(header, body).expect("decode")
    }

    #[test]
    fn hello_round_trips() {
        let f = Frame::new(
            7,
            Body::Hello(Hello { protocol: PROTOCOL_VERSION, agent: "guest-agent/0.1".into() }),
        );
        assert_eq!(round_trip(&f), f);
    }

    #[test]
    fn ping_pong_have_empty_bodies() {
        for body in [Body::Ping, Body::Pong] {
            let f = Frame::new(42, body);
            let bytes = f.encode().unwrap();
            assert_eq!(bytes.len(), HEADER_LEN, "ping/pong carry no body");
            assert_eq!(round_trip(&f), f);
        }
    }

    #[test]
    fn log_chunk_round_trips_and_preserves_corr_id() {
        let f = Frame::new(
            0,
            Body::LogChunk(LogChunk { seq: 3, data: "hello from guest".into(), last: true }),
        );
        let got = round_trip(&f);
        assert_eq!(got, f);
        assert_eq!(got.corr_id, 0);
    }

    #[test]
    fn goodbye_round_trips() {
        let f = Frame::new(1, Body::Goodbye(Goodbye { reason: "shutdown".into() }));
        assert_eq!(round_trip(&f), f);
    }

    #[test]
    fn rejects_wrong_version() {
        let f = Frame::new(1, Body::Ping);
        let mut bytes = f.encode().unwrap();
        bytes[0] = PROTOCOL_VERSION.wrapping_add(1);
        let (header, body) = bytes.split_at(HEADER_LEN);
        let err = Frame::decode(header, body).unwrap_err();
        assert!(matches!(err, Error::Ipc(m) if m.contains("protocol version")));
    }

    #[test]
    fn rejects_unknown_type() {
        let f = Frame::new(1, Body::Ping);
        let mut bytes = f.encode().unwrap();
        bytes[1] = 0xff;
        let (header, body) = bytes.split_at(HEADER_LEN);
        let err = Frame::decode(header, body).unwrap_err();
        assert!(matches!(err, Error::Ipc(m) if m.contains("unknown message type")));
    }

    #[test]
    fn rejects_length_mismatch() {
        let f = Frame::new(1, Body::Hello(Hello { protocol: 1, agent: "x".into() }));
        let bytes = f.encode().unwrap();
        let (header, body) = bytes.split_at(HEADER_LEN);
        // Truncate the body by one byte — the declared length no longer matches.
        let err = Frame::decode(header, &body[..body.len() - 1]).unwrap_err();
        assert!(matches!(err, Error::Ipc(m) if m.contains("body length")));
    }

    #[test]
    fn rejects_short_header() {
        let err = Frame::decode(&[0u8; HEADER_LEN - 1], &[]).unwrap_err();
        assert!(matches!(err, Error::Ipc(m) if m.contains("short header")));
    }

    #[test]
    fn rejects_body_on_empty_message() {
        // Hand-craft a Ping header that lies about carrying a 1-byte body.
        let mut header = vec![PROTOCOL_VERSION, MsgType::Ping as u8];
        header.extend_from_slice(&0u64.to_le_bytes());
        header.extend_from_slice(&1u32.to_le_bytes());
        let err = Frame::decode(&header, &[0xaa]).unwrap_err();
        assert!(matches!(err, Error::Ipc(m) if m.contains("empty-body message")));
    }

    #[test]
    fn body_len_from_header_reads_declared_length() {
        let f = Frame::new(
            9,
            Body::LogChunk(LogChunk { seq: 1, data: "abc".into(), last: false }),
        );
        let bytes = f.encode().unwrap();
        let declared = Frame::body_len_from_header(&bytes[..HEADER_LEN]).unwrap();
        assert_eq!(declared as usize, bytes.len() - HEADER_LEN);
    }
}
