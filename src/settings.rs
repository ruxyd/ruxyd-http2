//! Sequential SETTINGS values (RFC 9113 sections 6.5.1--6.5.3).
//!
//! Decode and apply one parameter at a time. In particular, repeated
//! INITIAL_WINDOW_SIZE parameters must each adjust active stream windows;
//! collecting them in a map would hide a required overflow check.

use crate::error::ErrorCode;
use crate::flow::{INITIAL_WINDOW_SIZE as INITIAL_FLOW_WINDOW, MAX_WINDOW_SIZE};
use crate::frame::{DEFAULT_MAX_FRAME_SIZE, MAX_FRAME_SIZE};

/// A setting is a 16-bit identifier followed by a 32-bit value.
pub const SETTING_LEN: usize = 6;
/// RFC 9113 section 6.5.2: initial HPACK decoder table bound.
pub const DEFAULT_HEADER_TABLE_SIZE: u32 = 4096;

pub const HEADER_TABLE_SIZE: u16 = 0x01;
pub const ENABLE_PUSH: u16 = 0x02;
pub const MAX_CONCURRENT_STREAMS: u16 = 0x03;
pub const INITIAL_WINDOW_SIZE: u16 = 0x04;
pub const MAX_FRAME_SIZE_SETTING: u16 = 0x05;
pub const MAX_HEADER_LIST_SIZE: u16 = 0x06;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Setting {
    pub identifier: u16,
    pub value: u32,
}

impl Setting {
    pub fn decode(bytes: [u8; SETTING_LEN]) -> Self {
        Self {
            identifier: u16::from_be_bytes([bytes[0], bytes[1]]),
            value: u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]),
        }
    }

    pub fn encode(self) -> [u8; SETTING_LEN] {
        let identifier = self.identifier.to_be_bytes();
        let value = self.value.to_be_bytes();
        [
            identifier[0],
            identifier[1],
            value[0],
            value[1],
            value[2],
            value[3],
        ]
    }

    /// Validate a parameter received by the server. Unsupported extension
    /// identifiers are ignored, including extensions we do not negotiate
    /// (RFC 9113 sections 5.5 and 6.5.2).
    pub fn validate_server(self) -> Result<(), ErrorCode> {
        match self.identifier {
            ENABLE_PUSH if self.value > 1 => Err(ErrorCode::ProtocolError),
            INITIAL_WINDOW_SIZE if self.value > MAX_WINDOW_SIZE as u32 => {
                Err(ErrorCode::FlowControlError)
            }
            MAX_FRAME_SIZE_SETTING
                if !(DEFAULT_MAX_FRAME_SIZE as u32..=MAX_FRAME_SIZE as u32)
                    .contains(&self.value) =>
            {
                Err(ErrorCode::ProtocolError)
            }
            _ => Ok(()),
        }
    }
}

/// One parameter's effects, before active-stream window adjustment.
/// The connection must finish those adjustments before the next parameter
/// or frame, and must queue the ACK only after the entire SETTINGS frame.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SettingChange {
    pub changed: bool,
    pub initial_window_delta: i64,
    /// The encoder defers its size-update flag until our ACK is queued.
    /// This is unrelated to the peer acknowledging our decoder settings.
    pub header_table_size_changed: bool,
}

/// Directional constraints advertised by a client. These never replace
/// the server's independent input or memory limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerSettings {
    pub header_table_size: u32,
    pub enable_push: bool,
    /// `None` is the RFC's initial unlimited value; zero is a real bound.
    pub max_concurrent_streams: Option<u32>,
    pub initial_window_size: u32,
    pub max_frame_size: usize,
    /// An advisory decoded name + value + 32 limit, not an encoded byte
    /// limit. The server records it without truncating response fields.
    pub max_header_list_size: Option<u32>,
}

impl Default for PeerSettings {
    fn default() -> Self {
        Self {
            header_table_size: DEFAULT_HEADER_TABLE_SIZE,
            enable_push: true,
            max_concurrent_streams: None,
            initial_window_size: INITIAL_FLOW_WINDOW,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_header_list_size: None,
        }
    }
}

impl PeerSettings {
    /// Apply exactly one wire parameter in receive order. Invalid values
    /// leave this value unchanged; unsupported identifiers do nothing.
    /// Window changes still require the connection's checked per-stream
    /// adjustment, which may itself yield a connection FLOW_CONTROL_ERROR.
    pub fn apply(&mut self, setting: Setting) -> Result<SettingChange, ErrorCode> {
        setting.validate_server()?;
        let mut change = SettingChange::default();
        match setting.identifier {
            HEADER_TABLE_SIZE => {
                change.changed = self.header_table_size != setting.value;
                change.header_table_size_changed = change.changed;
                self.header_table_size = setting.value;
            }
            ENABLE_PUSH => {
                let enabled = setting.value != 0;
                change.changed = self.enable_push != enabled;
                self.enable_push = enabled;
            }
            MAX_CONCURRENT_STREAMS => {
                change.changed = self.max_concurrent_streams != Some(setting.value);
                self.max_concurrent_streams = Some(setting.value);
            }
            INITIAL_WINDOW_SIZE => {
                change.initial_window_delta =
                    i64::from(setting.value) - i64::from(self.initial_window_size);
                change.changed = change.initial_window_delta != 0;
                self.initial_window_size = setting.value;
            }
            MAX_FRAME_SIZE_SETTING => {
                change.changed = self.max_frame_size != setting.value as usize;
                self.max_frame_size = setting.value as usize;
            }
            MAX_HEADER_LIST_SIZE => {
                change.changed = self.max_header_list_size != Some(setting.value);
                self.max_header_list_size = Some(setting.value);
            }
            _ => {}
        }
        Ok(change)
    }
}

/// Incremental setting decoder with a constant six-octet storage bound.
/// A connection can stop between values when its work budget runs out.
#[derive(Debug, Default)]
pub struct SettingDecoder {
    bytes: [u8; SETTING_LEN],
    filled: usize,
}

impl SettingDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, input: &[u8]) -> (usize, Option<Setting>) {
        let count = (SETTING_LEN - self.filled).min(input.len());
        self.bytes[self.filled..self.filled + count].copy_from_slice(&input[..count]);
        self.filled += count;
        if self.filled != SETTING_LEN {
            return (count, None);
        }
        self.filled = 0;
        (count, Some(Setting::decode(self.bytes)))
    }

    pub const fn is_partial(&self) -> bool {
        self.filled != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::SendWindow;

    #[test]
    fn setting_limits_and_error_codes_follow_9113() {
        for (identifier, value, expected) in [
            (ENABLE_PUSH, 0, Ok(())),
            (ENABLE_PUSH, 1, Ok(())),
            (ENABLE_PUSH, 2, Err(ErrorCode::ProtocolError)),
            (INITIAL_WINDOW_SIZE, 0x7fff_ffff, Ok(())),
            (
                INITIAL_WINDOW_SIZE,
                0x8000_0000,
                Err(ErrorCode::FlowControlError),
            ),
            (
                MAX_FRAME_SIZE_SETTING,
                16_383,
                Err(ErrorCode::ProtocolError),
            ),
            (MAX_FRAME_SIZE_SETTING, 16_384, Ok(())),
            (MAX_FRAME_SIZE_SETTING, 16_777_215, Ok(())),
            (
                MAX_FRAME_SIZE_SETTING,
                16_777_216,
                Err(ErrorCode::ProtocolError),
            ),
            (MAX_CONCURRENT_STREAMS, 0, Ok(())),
            (HEADER_TABLE_SIZE, u32::MAX, Ok(())),
            (MAX_HEADER_LIST_SIZE, u32::MAX, Ok(())),
            (0, u32::MAX, Ok(())),
            (0x8, u32::MAX, Ok(())), // extended CONNECT is not supported
            (0xffff, u32::MAX, Ok(())),
        ] {
            assert_eq!(Setting { identifier, value }.validate_server(), expected);
        }
    }

    #[test]
    fn sequential_window_changes_cannot_hide_intermediate_overflow() {
        let mut peer = PeerSettings::default();
        let mut window = SendWindow::new(i32::MAX);
        // The final parameter restores the old value, but the first
        // increment must still detect the overflow in an active stream.
        let first = peer
            .apply(Setting {
                identifier: INITIAL_WINDOW_SIZE,
                value: 65_536,
            })
            .unwrap();
        assert_eq!(first.initial_window_delta, 1);
        assert_eq!(
            window.adjust(first.initial_window_delta),
            Err(crate::flow::FlowError::Overflow)
        );
        let second = peer
            .apply(Setting {
                identifier: INITIAL_WINDOW_SIZE,
                value: 65_535,
            })
            .unwrap();
        assert_eq!(second.initial_window_delta, -1);
        assert_eq!(peer.initial_window_size, 65_535);
    }

    #[test]
    fn same_values_and_unsupported_settings_are_not_progress() {
        let mut peer = PeerSettings::default();
        for setting in [
            Setting {
                identifier: INITIAL_WINDOW_SIZE,
                value: 65_535,
            },
            Setting {
                identifier: HEADER_TABLE_SIZE,
                value: 4096,
            },
            Setting {
                identifier: ENABLE_PUSH,
                value: 1,
            },
            Setting {
                identifier: MAX_FRAME_SIZE_SETTING,
                value: 16_384,
            },
            Setting {
                identifier: 0xffff,
                value: 12345,
            },
        ] {
            assert_eq!(peer.apply(setting), Ok(SettingChange::default()));
        }
        assert!(
            peer.apply(Setting {
                identifier: MAX_HEADER_LIST_SIZE,
                value: 0
            })
            .unwrap()
            .changed
        );
        assert_eq!(peer.max_header_list_size, Some(0));
        let before = peer;
        assert_eq!(
            peer.apply(Setting {
                identifier: INITIAL_WINDOW_SIZE,
                value: 0x8000_0000
            }),
            Err(ErrorCode::FlowControlError)
        );
        assert_eq!(peer, before);
    }

    #[test]
    fn all_input_splits_preserve_parameter_order_and_stop_at_one_value() {
        // Literal wire bytes: INITIAL_WINDOW_SIZE=0, then the maximum.
        let wire = [0, 4, 0, 0, 0, 0, 0, 4, 0x7f, 0xff, 0xff, 0xff];
        for step in 1..=wire.len() {
            let mut decoder = SettingDecoder::new();
            let mut settings = Vec::new();
            for part in wire.chunks(step) {
                let mut used = 0;
                while used < part.len() {
                    let (count, setting) = decoder.push(&part[used..]);
                    assert!(count > 0);
                    used += count;
                    if let Some(setting) = setting {
                        settings.push(setting);
                    }
                }
            }
            assert!(!decoder.is_partial());
            assert_eq!(
                settings,
                vec![
                    Setting {
                        identifier: 4,
                        value: 0
                    },
                    Setting {
                        identifier: 4,
                        value: 0x7fff_ffff
                    }
                ]
            );
            assert_eq!(settings[1].encode(), wire[6..]);
        }
    }
}
