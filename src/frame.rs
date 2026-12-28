//! HTTP/2 frame envelopes and checks that do not require a frame payload.
//!
//! The connection validates the stream state, the client preface, and the
//! uninterrupted HEADERS/CONTINUATION sequence. These checks run as soon as
//! the nine header octets arrive, before buffering any advertised payload.

use crate::error::ErrorCode;

/// RFC 9113 section 4.1: the frame envelope is always nine octets.
pub const HEADER_LEN: usize = 9;
/// RFC 9113 section 4.2: initial and smallest permitted maximum frame size.
pub const DEFAULT_MAX_FRAME_SIZE: usize = 1 << 14;
/// The frame length field has 24 bits.
pub const MAX_FRAME_SIZE: usize = (1 << 24) - 1;
/// RFC 9113 section 5.1.1: stream identifiers have 31 significant bits.
pub const MAX_STREAM_ID: u32 = (1 << 31) - 1;

/// RFC 9113 section 6.3: dependency and weight, also in priority HEADERS.
pub const PRIORITY_PAYLOAD_LEN: usize = 5;
/// RFC 9113 section 6.4: the 32-bit reset error code.
pub const RST_STREAM_PAYLOAD_LEN: usize = 4;
/// RFC 9113 section 6.7: the opaque PING payload.
pub const PING_PAYLOAD_LEN: usize = 8;
/// RFC 9113 section 6.8: last stream ID and error code, before debug data.
pub const GOAWAY_MIN_PAYLOAD_LEN: usize = 8;
/// RFC 9113 section 6.9: reserved bit and 31-bit increment.
pub const WINDOW_UPDATE_PAYLOAD_LEN: usize = 4;

pub const DATA: u8 = 0x00;
pub const HEADERS: u8 = 0x01;
pub const PRIORITY: u8 = 0x02;
pub const RST_STREAM: u8 = 0x03;
pub const SETTINGS: u8 = 0x04;
pub const PUSH_PROMISE: u8 = 0x05;
pub const PING: u8 = 0x06;
pub const GOAWAY: u8 = 0x07;
pub const WINDOW_UPDATE: u8 = 0x08;
pub const CONTINUATION: u8 = 0x09;
/// RFC 7838 section 4. A server ignores ALTSVC received from a client.
pub const ALTSVC: u8 = 0x0a;

pub const END_STREAM: u8 = 0x01;
pub const ACK: u8 = 0x01;
pub const END_HEADERS: u8 = 0x04;
pub const PADDED: u8 = 0x08;
pub const PRIORITY_FLAG: u8 = 0x20;

/// A scoped wire error. `None` identifies a connection error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameError {
    pub code: ErrorCode,
    pub stream_id: Option<u32>,
}

impl FrameError {
    pub const fn connection(code: ErrorCode) -> Self {
        Self {
            code,
            stream_id: None,
        }
    }

    pub const fn stream(code: ErrorCode, stream_id: u32) -> Self {
        Self {
            code,
            stream_id: Some(stream_id),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub length: usize,
    pub kind: u8,
    pub flags: u8,
    pub stream_id: u32,
}

impl Header {
    /// Decode only the envelope, ignoring the reserved stream ID bit as
    /// required by RFC 9113 section 4.1.
    pub fn decode(bytes: &[u8; HEADER_LEN]) -> Self {
        Self {
            length: (usize::from(bytes[0]) << 16)
                | (usize::from(bytes[1]) << 8)
                | usize::from(bytes[2]),
            kind: bytes[3],
            flags: bytes[4],
            stream_id: u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) & MAX_STREAM_ID,
        }
    }

    /// Encode a locally constructed envelope with its reserved bit unset.
    ///
    /// # Panics
    ///
    /// Panics if a local frame length or stream ID does not fit the wire
    /// field. Peer envelopes decoded by [`Self::decode`] always fit.
    pub fn encode(self) -> [u8; HEADER_LEN] {
        assert!(
            self.length <= MAX_FRAME_SIZE,
            "frame length exceeds 24 bits"
        );
        assert!(self.stream_id <= MAX_STREAM_ID, "stream ID exceeds 31 bits");
        let id = self.stream_id.to_be_bytes();
        [
            (self.length >> 16) as u8,
            (self.length >> 8) as u8,
            self.length as u8,
            self.kind,
            self.flags,
            id[0],
            id[1],
            id[2],
            id[3],
        ]
    }

    pub const fn has(self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// Validate an incoming envelope for the server role (RFC 9113
    /// sections 4.2 and 6). Unknown types and undefined flags are ignored.
    /// Payload-dependent padding and flow-control checks belong to the
    /// connection; this function never waits for those bytes.
    pub fn validate_server(self, max_frame_size: usize) -> Result<(), FrameError> {
        use ErrorCode::{FrameSizeError, ProtocolError};
        if self.length > max_frame_size || self.length > MAX_FRAME_SIZE {
            return Err(FrameError::connection(FrameSizeError));
        }
        match self.kind {
            DATA | HEADERS | PRIORITY | RST_STREAM | PUSH_PROMISE | CONTINUATION
                if self.stream_id == 0 =>
            {
                return Err(FrameError::connection(ProtocolError));
            }
            SETTINGS | PING | GOAWAY if self.stream_id != 0 => {
                return Err(FrameError::connection(ProtocolError));
            }
            _ => {}
        }

        let valid_length = match self.kind {
            DATA => !self.has(PADDED) || self.length >= 1,
            HEADERS => {
                let padding_length_octet = usize::from(self.has(PADDED));
                let priority_octets = if self.has(PRIORITY_FLAG) {
                    PRIORITY_PAYLOAD_LEN
                } else {
                    0
                };
                self.length >= padding_length_octet + priority_octets
            }
            PRIORITY if self.length != PRIORITY_PAYLOAD_LEN => {
                // RFC 9113 section 6.3 explicitly makes this a stream
                // error. Self-dependencies are no longer an error.
                return Err(FrameError::stream(FrameSizeError, self.stream_id));
            }
            RST_STREAM => self.length == RST_STREAM_PAYLOAD_LEN,
            WINDOW_UPDATE => self.length == WINDOW_UPDATE_PAYLOAD_LEN,
            SETTINGS => {
                self.length.is_multiple_of(crate::settings::SETTING_LEN)
                    && (!self.has(ACK) || self.length == 0)
            }
            PUSH_PROMISE => {
                // RFC 9113 section 8.4: clients never push. This is
                // independent of the advertised push setting.
                return Err(FrameError::connection(ProtocolError));
            }
            PING => self.length == PING_PAYLOAD_LEN,
            GOAWAY => self.length >= GOAWAY_MIN_PAYLOAD_LEN,
            _ => true,
        };
        if !valid_length {
            return Err(FrameError::connection(FrameSizeError));
        }
        Ok(())
    }
}

/// A fixed-size accumulator. It stops exactly after one envelope and
/// leaves the payload and all following envelopes in the caller's slice.
#[derive(Debug, Default)]
pub struct HeaderDecoder {
    bytes: [u8; HEADER_LEN],
    filled: usize,
}

impl HeaderDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, input: &[u8]) -> (usize, Option<Header>) {
        let count = (HEADER_LEN - self.filled).min(input.len());
        self.bytes[self.filled..self.filled + count].copy_from_slice(&input[..count]);
        self.filled += count;
        if self.filled != HEADER_LEN {
            return (count, None);
        }
        let header = Header::decode(&self.bytes);
        self.filled = 0;
        (count, Some(header))
    }

    pub const fn is_partial(&self) -> bool {
        self.filled != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wire literals are independent of Header::encode. The reserved bit
    /// is deliberately set and an extra payload byte follows the header.
    #[test]
    fn envelope_in_every_split_stops_before_payload() {
        let wire = [0, 0, 8, PING, ACK, 0x80, 0, 0, 0, 0x42];
        let expected = Header {
            length: 8,
            kind: PING,
            flags: ACK,
            stream_id: 0,
        };
        for split in 0..HEADER_LEN {
            let mut decoder = HeaderDecoder::new();
            let (count, result) = decoder.push(&wire[..split]);
            assert_eq!(count, split);
            assert_eq!(result, None);
            assert_eq!(decoder.is_partial(), split != 0);
            let (count, result) = decoder.push(&wire[split..]);
            assert_eq!(count, HEADER_LEN - split);
            assert_eq!(result, Some(expected));
            assert!(!decoder.is_partial());
        }
        assert_eq!(expected.encode(), [0, 0, 8, PING, ACK, 0, 0, 0, 0]);
        let large = Header {
            length: 0x01_02_03,
            kind: DATA,
            flags: 0,
            stream_id: 0x04_05_06_07,
        };
        let wire = [1, 2, 3, DATA, 0, 4, 5, 6, 7];
        assert_eq!((large.encode(), Header::decode(&wire)), (wire, large));
    }

    #[test]
    fn errors_are_decidable_without_payload_and_keep_rfc_scope() {
        use ErrorCode::{FrameSizeError, ProtocolError};
        // RFC 9113 sections 6.1--6.10. The last column is the stream
        // scope; None means GOAWAY. A malformed PRIORITY is exceptional.
        let cases = [
            (DATA, 0, 0, 0, ProtocolError, None),
            (DATA, PADDED, 0, 1, FrameSizeError, None),
            (HEADERS, 0, 0, 0, ProtocolError, None),
            (HEADERS, PRIORITY_FLAG, 4, 1, FrameSizeError, None),
            (HEADERS, PADDED | PRIORITY_FLAG, 5, 1, FrameSizeError, None),
            (PRIORITY, 0, 5, 0, ProtocolError, None),
            (PRIORITY, 0, 4, 3, FrameSizeError, Some(3)),
            (RST_STREAM, 0, 4, 0, ProtocolError, None),
            (RST_STREAM, 0, 3, 1, FrameSizeError, None),
            (SETTINGS, 0, 0, 1, ProtocolError, None),
            (SETTINGS, 0, 5, 0, FrameSizeError, None),
            (SETTINGS, ACK, 6, 0, FrameSizeError, None),
            (PUSH_PROMISE, END_HEADERS, 4, 1, ProtocolError, None),
            (PING, 0, 8, 1, ProtocolError, None),
            (PING, ACK, 7, 0, FrameSizeError, None),
            (GOAWAY, 0, 8, 1, ProtocolError, None),
            (GOAWAY, 0, 7, 0, FrameSizeError, None),
            (WINDOW_UPDATE, 0, 3, 1, FrameSizeError, None),
            (CONTINUATION, END_HEADERS, 0, 0, ProtocolError, None),
            (0xfa, 0, DEFAULT_MAX_FRAME_SIZE + 1, 7, FrameSizeError, None),
        ];
        for (kind, flags, length, stream_id, code, scope) in cases {
            let result = Header {
                length,
                kind,
                flags,
                stream_id,
            }
            .validate_server(DEFAULT_MAX_FRAME_SIZE);
            assert_eq!(
                result,
                Err(FrameError {
                    code,
                    stream_id: scope,
                }),
                "kind={kind:#x}, flags={flags:#x}, length={length}, id={stream_id}"
            );
        }
    }

    #[test]
    fn ignored_flags_and_unknown_types_do_not_add_restrictions() {
        for header in [
            Header {
                length: 0,
                kind: DATA,
                flags: 0xf0,
                stream_id: 1,
            },
            Header {
                length: 0,
                kind: HEADERS,
                flags: 0xc0,
                stream_id: 1,
            },
            Header {
                length: 5,
                kind: PRIORITY,
                flags: 0xff,
                stream_id: 1,
            },
            Header {
                length: 0,
                kind: SETTINGS,
                flags: 0xfe,
                stream_id: 0,
            },
            Header {
                length: 8,
                kind: PING,
                flags: 0xff,
                stream_id: 0,
            },
            Header {
                length: 0,
                kind: CONTINUATION,
                flags: 0xff,
                stream_id: 1,
            },
            Header {
                length: 0,
                kind: 0xff,
                flags: 0xff,
                stream_id: 0,
            },
            Header {
                length: DEFAULT_MAX_FRAME_SIZE,
                kind: 0xff,
                flags: 0xff,
                stream_id: MAX_STREAM_ID,
            },
        ] {
            assert_eq!(header.validate_server(DEFAULT_MAX_FRAME_SIZE), Ok(()));
        }
    }
}
